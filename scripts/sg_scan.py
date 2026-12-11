#!/usr/bin/env python3
"""Structural fail-open detection with ast-grep, replacing the two-line regex windows.

Why this exists: the regex sweep found the connector bug but also produced ~75 hits per repo, most of
them the same helper seen from different callers or plain noise (`BasicRuleNoMatchAllRegexValidator`
matched a "match-all" pattern). Text windows cannot tell a guard from a mention. ast-grep matches
syntax, so the shapes below are expressed as code: an empty-collection guard that returns allow, a
list built from `get(key, [])` and concatenated, a template that passes a list straight through, a
nullish default that grants, a broad except around an authorization call.

Usage:
    python3 scripts/sg_scan.py <repo-root> --repo owner/name [--json state/sg-hits.json]
    python3 scripts/sg_scan.py --calibrate          # known-bug fixture assertions
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

WORKSPACE = Path(os.environ.get('BOUNTY_WORKSPACE', str(Path.home() / 'bounty-workspace')))
# NEVER resolve via bare `sg`: /usr/bin/sg is util-linux setgroups, and a cron PATH without
# ~/.local/bin picks it up and runs `sg run --pattern ...` against the wrong program. The binary must
# also identify itself as ast-grep before it is trusted.
CANDIDATES = [
    shutil.which('ast-grep'),
    str(WORKSPACE / 'toolchains' / 'bin' / 'ast-grep'),
    str(Path.home() / '.local' / 'bin' / 'ast-grep'),
    '/usr/local/bin/ast-grep',
]


def _safe_exists(path_str: str | None) -> bool:
    if not path_str:
        return False
    try:
        return Path(path_str).exists()
    except OSError:
        return False


AST_GREP = next((c for c in CANDIDATES if _safe_exists(c)), '')
MAX_HITS_PER_RULE = 40
TIMEOUT = 120

# Each rule is a shape, not a string: <lang> + an ast-grep pattern. Score mirrors the old weights so
# the promotion floor (8) keeps its meaning.
SG_RULES = [
    {'id': 'empty-means-allow', 'lang': 'python', 'weight': 6, 'context': True,
     'why': 'an empty identity/ACL collection returns allow instead of deny',
     'pattern': 'if not $IDS:\n    return True'},
    {'id': 'empty-means-allow-js', 'lang': 'javascript', 'weight': 6, 'context': True,
     'why': 'an empty collection returns allow instead of deny',
     'pattern': 'if (!$X.length) return true'},
    {'id': 'empty-acl-list-set', 'lang': 'python', 'weight': 7, 'context': True,
     'why': 'an access-control list is written from possibly-empty input with no fallback, so the '
            'document records "nobody" as an empty array (the connector bug)',
     'pattern': '$D.get($K, []) + $A'},
    # ast-grep's Python dict patterns match a dict with exactly those keys, and the real site sits in
    # a dict that also carries "source" — so this one shape stays textual. Measured: it fires on the
    # known bug and on 4 sibling connectors, which is acceptable precision for a 7-weight rule.
    {'id': 'dls-query-empty-passthrough', 'weight': 7, 'context': True, 'text': True,
     'why': 'a document-level-security template is handed a list that may be empty; an empty terms '
            'clause means no restriction',
     'rx': r'"access_control"\s*:\s*[\w.\[\]]+' },
    {'id': 'default-allow-js', 'lang': 'javascript', 'weight': 5, 'context': True,
     'why': 'a permission default grants access when the decision value is missing',
     'pattern': '$X ?? true'},
    {'id': 'default-allow-or-js', 'lang': 'javascript', 'weight': 5, 'context': True,
     'why': 'a permission default grants access when the decision value is falsy',
     'pattern': '$X || true'},
    {'id': 'empty-guard-skips-filter', 'lang': 'python', 'weight': 5, 'context': True,
     'why': 'a filter is only applied when the collection is non-empty, so empty falls through',
     'pattern': 'if len($IDS) > 0:\n    $BODY'},
    {'id': 'caught-authz-error', 'lang': 'python', 'weight': 4, 'context': True,
     'why': 'an authorization failure is swallowed, leaving the request to proceed',
     'pattern': 'try:\n    $CALL\nexcept Exception:\n    pass'},
    {'id': 'empty-means-allow-go', 'lang': 'go', 'weight': 6, 'context': True,
     'why': 'an empty collection grants instead of denies',
     'pattern': 'if len($X) == 0 {\n    return true\n}'},
    {'id': 'default-allow-go', 'lang': 'go', 'weight': 5, 'context': True,
     'why': 'a zero-value authorization decision defaults to allow',
     'pattern': 'return $X == nil || *$X'},
    # Multi-class high-payout rules across TS, Go, PHP, and Ruby (priority non-K8s source targets).
    {'id': 'empty-means-allow-ts', 'lang': 'typescript', 'weight': 6, 'context': True,
     'why': 'an empty collection returns allow instead of deny in TypeScript',
     'pattern': 'if (!$X.length) return true'},
    {'id': 'default-allow-ts', 'lang': 'typescript', 'weight': 5, 'context': True,
     'why': 'a nullish permission default grants access in TypeScript',
     'pattern': '$X ?? true'},
    {'id': 'origin-includes-bypass-ts', 'lang': 'typescript', 'weight': 7, 'context': True,
     'why': 'origin/host check uses substring includes() which can be bypassed by attacker-controlled domain suffixes',
     'pattern': '$ORIGIN.includes($HOST)'},
    {'id': 'redirect-startswith-ts', 'lang': 'typescript', 'weight': 6, 'context': True,
     'why': 'redirect or URL validation uses startsWith() which can be bypassed by protocol-relative or prefix-matching URLs',
     'pattern': '$URL.startsWith($PREFIX)'},
    {'id': 'exec-shell-go', 'lang': 'go', 'weight': 7, 'context': True,
     'why': 'shell command execution sink in Go; check if any argument reaches it unescaped',
     'pattern': 'exec.Command("sh", "-c", $CMD)'},
    {'id': 'path-join-traversal-go', 'lang': 'go', 'weight': 6, 'context': True,
     'why': 'filepath.Join cleans ../ inside the joined path and does not enforce containment under base',
     'pattern': 'filepath.Join($BASE, $USER)'},
    {'id': 'unserialize-php', 'lang': 'php', 'weight': 7, 'context': True,
     'why': 'PHP unserialize() sink; check whether allowed_classes is restricted and input is trusted',
     'pattern': 'unserialize($DATA)'},
    {'id': 'exec-sink-php', 'lang': 'php', 'weight': 7, 'context': True,
     'why': 'PHP shell_exec() command sink; check input sanitization and escaping',
     'pattern': 'shell_exec($CMD)'},
    {'id': 'dynamic-send-ruby', 'lang': 'ruby', 'weight': 6, 'context': True,
     'why': 'dynamic Ruby dispatch via public_send(); check whether method name is user-controlled',
     'pattern': '$OBJ.public_send($M, $$$ARGS)'},
]


def available() -> str:
    """Path to a working ast-grep, or '' when it is absent or is some other `sg`."""
    for candidate in [AST_GREP] + [c for c in CANDIDATES if c and c != AST_GREP]:
        if not candidate or not Path(candidate).exists():
            continue
        try:
            done = subprocess.run([candidate, '--version'], capture_output=True, text=True, timeout=20)
        except (OSError, subprocess.SubprocessError):
            continue
        if done.returncode == 0 and 'ast-grep' in (done.stdout or ''):
            return candidate
    return ''


def _context_windows(text: str) -> bool:
    import re
    return bool(re.search(r'acl|authz|authoriz|authoris|permission|access_control|role|tenant|scope|'
                          r'visibility|security', text, re.I))


def _text_rule(root: Path, rule: dict) -> list[dict]:
    """Regex fallback for shapes ast-grep's Python dict patterns cannot express."""
    import re
    hits, rx = [], re.compile(rule['rx'])
    for path in sorted(root.rglob('*.py')):
        if any(part in {'.git', 'node_modules', 'vendor', 'tests', 'test'} for part in path.parts):
            continue
        try:
            if path.stat().st_size > 1_500_000:
                continue
            text = path.read_text(encoding='utf-8', errors='ignore')
        except OSError:
            continue
        for number, line in enumerate(text.splitlines(), 1):
            if rx.search(line):
                hits.append({'file': str(path.relative_to(root)), 'line': number,
                             'pattern': rule['id'], 'score': rule['weight'], 'why': rule['why'],
                             'snippet': line.strip()[:200]})
                if len(hits) >= MAX_HITS_PER_RULE:
                    return hits
    return hits


def run_rule(root: Path, rule: dict, binary: str = '') -> list[dict]:
    """Matches for one rule across a repo, as hit dicts."""
    if rule.get('text'):
        return _text_rule(root, rule)
    binary = binary or available()
    if not binary:
        return []
    cmd = [binary, 'run', '--pattern', rule['pattern'], '--lang', rule['lang'],
           '--json=stream', str(root)]
    try:
        done = subprocess.run(cmd, capture_output=True, text=True, timeout=TIMEOUT)
    except (OSError, subprocess.SubprocessError):
        return []
    hits = []
    for line in (done.stdout or '').splitlines():
        line = line.strip()
        if not line.startswith('{'):
            continue
        try:
            match = json.loads(line)
        except ValueError:
            continue
        path = match.get('file') or ''
        start = ((match.get('range') or {}).get('start') or {}).get('line')
        if not path or start is None:
            continue
        rel = str(Path(path).relative_to(root)) if str(path).startswith(str(root)) else str(path)
        snippet = ' '.join(str(match.get('lines') or match.get('text') or '').split())[:200]
        hits.append({'file': rel, 'line': int(start) + 1, 'pattern': rule['id'],
                     'score': rule['weight'], 'why': rule['why'], 'snippet': snippet})
        if len(hits) >= MAX_HITS_PER_RULE:
            break
    return hits


def scan_repo(root: Path, repo: str = '', rules=None) -> list[dict]:
    """All structural hits in a repo, deduped, best first."""
    root = Path(root)
    binary = available()
    if not binary:
        return []
    collected = []
    for rule in (rules or SG_RULES):
        collected.extend(run_rule(root, rule, binary=binary))
    # Adjacent matches of the same rule on one construct (a guard and its body) collapse to one.
    kept = []
    for hit in sorted(collected, key=lambda h: h['score'], reverse=True):
        if any(k['file'] == hit['file'] and k['pattern'] == hit['pattern']
               and abs(k['line'] - hit['line']) <= 2 for k in kept):
            continue
        kept.append(hit)
    for hit in kept:
        hit['repo'] = repo
        try:
            text = (root / hit['file']).read_text(encoding='utf-8', errors='ignore')[:200_000]
        except OSError:
            text = ''
        if _context_windows(text):
            hit['score'] += 2
    return sorted(kept, key=lambda h: h['score'], reverse=True)


CALIBRATION = {
    'repo': 'elastic/connectors',
    'must_find': [
        ('empty-acl-list-set', 'sharepoint/sharepoint_server/datasource.py'),
        ('dls-query-empty-passthrough', 'connectors/access_control.py'),
    ],
    'max_total': 60,
}


def calibrate(root: Path) -> tuple[bool, list[str]]:
    """Does the sweep still find the one bug we fully analysed, and does it stay quiet otherwise?"""
    hits = scan_repo(root, CALIBRATION['repo'])
    notes, ok = [], True
    for pattern, fragment in CALIBRATION['must_find']:
        found = [h for h in hits if h['pattern'] == pattern and fragment in h['file']]
        if found:
            notes.append(f'FOUND {pattern} at {found[0]["file"]}:{found[0]["line"]}')
        else:
            ok = False
            notes.append(f'MISSING {pattern} in {fragment}')
    if len(hits) > CALIBRATION['max_total']:
        ok = False
        notes.append(f'too noisy: {len(hits)} hits > {CALIBRATION["max_total"]}')
    else:
        notes.append(f'{len(hits)} hits total (limit {CALIBRATION["max_total"]})')
    return ok, notes


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('root', nargs='?', default='')
    ap.add_argument('--repo', default='')
    ap.add_argument('--json', default='')
    ap.add_argument('--calibrate', action='store_true')
    args = ap.parse_args(argv)
    if not available():
        print('ast-grep not found on PATH', file=sys.stderr)
        return 2
    if args.calibrate:
        if not args.root:
            print('--calibrate needs a repo root', file=sys.stderr)
            return 2
        ok, notes = calibrate(Path(args.root))
        for note in notes:
            print(note)
        print('CALIBRATION', 'PASS' if ok else 'FAIL')
        return 0 if ok else 1
    if not args.root:
        print('give a repo root', file=sys.stderr)
        return 2
    hits = scan_repo(Path(args.root), args.repo or Path(args.root).name)
    for hit in hits[:20]:
        print(f'[{hit["score"]}] {hit["pattern"]:28} {hit["file"]}:{hit["line"]}')
        print(f'    {hit["snippet"][:110]}')
    print(f'{len(hits)} structural hit(s)')
    if args.json:
        Path(args.json).write_text(json.dumps({'repo': args.repo, 'hits': hits}, indent=1))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
